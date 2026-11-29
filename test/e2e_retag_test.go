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

//go:build e2e && !cross && !kms && !registry

package test

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	in_toto "github.com/in-toto/attestation/go/v1"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	pbdsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	sgbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/sigstore/cosign/v3/cmd/cosign/cli/attest"
	"github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v3/cmd/cosign/cli/sign"
	cliverify "github.com/sigstore/cosign/v3/cmd/cosign/cli/verify"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/cosign/v3/pkg/oci/static"
	sigs "github.com/sigstore/cosign/v3/pkg/signature"
)

// bundleMediaTypeV03 is the media type of the OCI layer that stores a
// sigstore bundle; it matches ociremote.WriteAttestationNewBundleFormat.
const bundleMediaTypeV03 = "application/vnd.dev.sigstore.bundle.v0.3+json"

// pushRandomImage writes a freshly generated random image to ref and returns
// its digest reference.
func pushRandomImage(t *testing.T, ref name.Reference) name.Digest {
	t.Helper()
	img, err := random.Image(512, 5)
	if err != nil {
		t.Fatal(err)
	}
	regClientOpts := registryClientOpts(context.Background())
	if err := remote.Write(ref, img, regClientOpts...); err != nil {
		t.Fatal(err)
	}
	desc, err := remote.Get(ref, regClientOpts...)
	if err != nil {
		t.Fatal(err)
	}
	return ref.Context().Digest(desc.Digest.String())
}

// tagDigest writes the image currently at digestRef under tagRef, so the tag
// points at the exact same manifest (and therefore the same digest).
func tagDigest(t *testing.T, tagRef, digestRef name.Reference) {
	t.Helper()
	regClientOpts := registryClientOpts(context.Background())
	img, err := remote.Image(digestRef, regClientOpts...)
	if err != nil {
		t.Fatalf("pulling image %s: %v", digestRef, err)
	}
	if err := remote.Write(tagRef, img, regClientOpts...); err != nil {
		t.Fatalf("writing tag %s: %v", tagRef, err)
	}
}

// referrerCount returns how many sigstore bundle referrers are attached to the
// given digest. Discovery always happens by digest, never by the mutable tag.
func referrerCount(t *testing.T, digest name.Digest) int {
	t.Helper()
	ctx := context.Background()
	idx, err := ociremote.Referrers(digest, bundleMediaTypeV03,
		ociremote.WithRemoteOptions(registryClientOpts(ctx)...))
	if err != nil {
		t.Fatalf("listing referrers for %s: %v", digest, err)
	}
	return len(idx.Manifests)
}

// cleanupDigestAttachments best-effort deletes the signature/attestation
// bundles and the OCI 1.0 fallback index attached to digest. The in-memory
// fake registry discards everything on shutdown, but a registry supplied via
// COSIGN_TEST_REPO persists between runs.
func cleanupDigestAttachments(t *testing.T, digest name.Digest) {
	t.Helper()
	ctx := context.Background()
	regClientOpts := registryClientOpts(ctx)
	idx, err := ociremote.Referrers(digest, bundleMediaTypeV03,
		ociremote.WithRemoteOptions(regClientOpts...))
	if err == nil {
		for _, manifest := range idx.Manifests {
			_ = remote.Delete(digest.Context().Digest(manifest.Digest.String()),
				regClientOpts...)
		}
	}
	fallbackTag := digest.Context().Tag(
		strings.Replace(digest.DigestStr(), ":", "-", 1))
	_ = remote.Delete(fallbackTag, regClientOpts...)
}

// fetchBundles loads every sigstore bundle attached to digest. Discovery goes
// through the referrers API (with fallback-tag support handled by the client),
// so the result is scoped to the object digest, never to a mutable tag.
func fetchBundles(t *testing.T, digest name.Digest) []*sgbundle.Bundle {
	t.Helper()
	ctx := context.Background()
	remoteOpts := []ociremote.Option{
		ociremote.WithRemoteOptions(registryClientOpts(ctx)...),
	}
	idx, err := ociremote.Referrers(digest, bundleMediaTypeV03, remoteOpts...)
	if err != nil {
		t.Fatalf("listing referrers for %s: %v", digest, err)
	}
	var bundles []*sgbundle.Bundle
	for _, manifest := range idx.Manifests {
		// manifest.Digest identifies the bundle image itself; pull that image
		// directly rather than re-querying the subject's referrers.
		img, err := ociremote.SignedImage(
			digest.Context().Digest(manifest.Digest.String()), remoteOpts...)
		if err != nil {
			t.Fatalf("pulling bundle image %s: %v", manifest.Digest, err)
		}
		layers, err := img.Layers()
		if err != nil {
			t.Fatalf("reading bundle layers %s: %v", manifest.Digest, err)
		}
		if len(layers) != 1 {
			t.Fatalf("expected one layer in bundle %s, got %d",
				manifest.Digest, len(layers))
		}
		rc, err := layers[0].Uncompressed()
		if err != nil {
			t.Fatalf("opening bundle layer %s: %v", manifest.Digest, err)
		}
		bundleBytes, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("reading bundle layer %s: %v", manifest.Digest, err)
		}
		bundle := &sgbundle.Bundle{}
		if err := bundle.UnmarshalJSON(bundleBytes); err != nil {
			t.Fatalf("unmarshaling bundle %s: %v", manifest.Digest, err)
		}
		bundles = append(bundles, bundle)
	}
	return bundles
}

// fetchBundleStatements loads every sigstore bundle attached to digest and
// returns the in-toto statements embedded in their DSSE envelopes. The
// statement subject digest is the identity the signature actually authenticates.
func fetchBundleStatements(t *testing.T, digest name.Digest) []*in_toto.Statement {
	t.Helper()
	var statements []*in_toto.Statement
	for _, bundle := range fetchBundles(t, digest) {
		dsseContent, ok := bundle.Content.(*protobundle.Bundle_DsseEnvelope)
		if !ok {
			t.Fatal("bundle does not contain a DSSE envelope")
		}
		statements = append(statements, decodeStatement(t, dsseContent.DsseEnvelope))
	}
	return statements
}

// fetchEnvelope returns the DSSE envelope of the single bundle attached to
// digest.
func fetchEnvelope(t *testing.T, digest name.Digest) *pbdsse.Envelope {
	t.Helper()
	bundles := fetchBundles(t, digest)
	if len(bundles) != 1 {
		t.Fatalf("expected one bundle on %s, got %d", digest, len(bundles))
	}
	return bundles[0].Content.(*protobundle.Bundle_DsseEnvelope).DsseEnvelope
}

func decodeStatement(t *testing.T, envelope *pbdsse.Envelope) *in_toto.Statement {
	t.Helper()
	// The protobuf-specs DSSE envelope stores the payload as raw bytes.
	statement := &in_toto.Statement{}
	if err := protojson.Unmarshal(envelope.Payload, statement); err != nil {
		t.Fatalf("unmarshaling in-toto statement: %v", err)
	}
	return statement
}

// digestHash converts a name.Digest ("sha256:hex") into a v1.Hash.
func digestHash(t *testing.T, digest name.Digest) v1.Hash {
	t.Helper()
	h, err := v1.NewHash(digest.DigestStr())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// assertSubjectDigest fails unless the statements carry exactly one subject
// whose sha256 digest matches want.
func assertSubjectDigest(t *testing.T, statements []*in_toto.Statement, want v1.Hash) {
	t.Helper()
	if len(statements) == 0 {
		t.Fatal("expected at least one signed statement, got none")
	}
	for _, statement := range statements {
		if len(statement.Subject) != 1 {
			t.Fatalf("expected exactly one statement subject, got %d",
				len(statement.Subject))
		}
		got, ok := statement.Subject[0].Digest["sha256"]
		if !ok {
			t.Fatalf("statement subject has no sha256 digest: %v",
				statement.Subject[0].Digest)
		}
		if got != want.Hex {
			t.Fatalf("signed identity digest mismatch: got sha256:%s, want %s",
				got, want)
		}
	}
}

// TestSignVerifyRetagKeepsDigestIdentity pins the OCI digest semantics of
// image signatures: a signature authenticates a content digest, and changing
// what a tag points at must never extend the digest protected by an existing
// signature.
//
// The scenario mirrors a release pipeline that consumes artifacts through a
// moving tag:
//  1. An image is pushed under a release tag and signed.
//  2. The same digest is exposed through a second tag to show the reference
//     name does not participate in the protected identity.
//  3. The release tag is repointed at a different image.
//  4. The original signature must still verify the original digest (by digest
//     and by the alias tag), while verification through the moved tag must
//     fail because the new content has no signature of its own.
func TestSignVerifyRetagKeepsDigestIdentity(t *testing.T) {
	repo, stop := reg(t)
	defer stop()
	td := t.TempDir()

	ctx := context.Background()
	regClientOpts := registryClientOpts(ctx)

	_, privKeyPath, pubKeyPath := keypair(t, td)

	imgRef, err := name.ParseReference(path.Join(repo, "cosign-retag-image:release"),
		name.WeakValidation)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Publish the first image and capture its digest.
	firstDigest := pushRandomImage(t, imgRef)
	t.Cleanup(func() {
		_ = remote.Delete(imgRef, regClientOpts...)
	})
	if firstDigest.Name() == imgRef.Name() {
		t.Fatal("test setup error: digest and tag reference must differ")
	}

	// Sign the image. No transparency log or other external Sigstore service
	// is involved: an empty signing config makes sign.SignCmd skip the tlog,
	// and verification runs with IgnoreTlog against the supplied public key.
	keyOpts := options.KeyOpts{
		KeyRef:           privKeyPath,
		PassFunc:         passFunc,
		SkipConfirmation: true,
	}
	signOpts := options.SignOptions{Upload: true}
	if err := sign.SignCmd(ctx, ro, keyOpts, signOpts, []string{imgRef.Name()}); err != nil {
		t.Fatalf("signing image: %v", err)
	}
	t.Cleanup(func() { cleanupDigestAttachments(t, firstDigest) })

	// The signed identity is the digest of the content, regardless of which
	// tag name was used on the command line.
	statements := fetchBundleStatements(t, firstDigest)
	assertSubjectDigest(t, statements, digestHash(t, firstDigest))
	for _, statement := range statements {
		if statement.PredicateType != "https://sigstore.dev/cosign/sign/v1" {
			t.Fatalf("unexpected sign predicate type: %s", statement.PredicateType)
		}
	}

	// Library-level verification through the tag resolves to the same digest
	// and succeeds.
	verifier, err := sigs.LoadPublicKey(ctx, pubKeyPath)
	if err != nil {
		t.Fatalf("loading public key: %v", err)
	}
	checkOpts := &cosign.CheckOpts{
		RegistryClientOpts: []ociremote.Option{
			ociremote.WithRemoteOptions(regClientOpts...),
		},
		SigVerifier: verifier,
		IgnoreTlog:  true,
		MaxWorkers:  10,
	}
	if _, _, err := cosign.VerifyImageAttestations(ctx, imgRef, checkOpts); err != nil {
		t.Fatalf("verifying signature through original tag: %v", err)
	}

	// The CLI verify path must behave the same way.
	if err := verify(pubKeyPath, imgRef.Name(), true, nil, true); err != nil {
		t.Fatalf("verifying signature through CLI: %v", err)
	}

	// 2. Expose the same digest under a second tag. The signature must verify
	// through either name because the name is not part of what is signed.
	aliasRef, err := name.ParseReference(path.Join(repo, "cosign-retag-image:stable"),
		name.WeakValidation)
	if err != nil {
		t.Fatal(err)
	}
	tagDigest(t, aliasRef, firstDigest)
	t.Cleanup(func() {
		_ = remote.Delete(aliasRef, regClientOpts...)
	})
	if err := verify(pubKeyPath, aliasRef.Name(), true, nil, true); err != nil {
		t.Fatalf("verifying signature through alias tag: %v", err)
	}

	// Only the original digest has a signature package attached.
	if got := referrerCount(t, firstDigest); got != 1 {
		t.Fatalf("expected one signature package on original digest, got %d", got)
	}

	// 3. Repoint the release tag at a different image with a new digest.
	secondDigest := pushRandomImage(t, imgRef)
	t.Cleanup(func() {
		_ = remote.Delete(secondDigest, regClientOpts...)
	})
	if secondDigest.Identifier() == firstDigest.Identifier() {
		t.Fatal("test setup error: retag must produce a different digest")
	}

	// The tag now resolves to the new content.
	resolved, err := ociremote.ResolveDigest(imgRef,
		ociremote.WithRemoteOptions(regClientOpts...))
	if err != nil {
		t.Fatalf("resolving moved tag: %v", err)
	}
	if resolved.Identifier() != secondDigest.Identifier() {
		t.Fatalf("tag still points at original digest: got %s, want %s",
			resolved.Identifier(), secondDigest.Identifier())
	}

	// 4. The existing signature does not follow the tag: verifying through the
	// moved tag fails, since no signature authenticates the new digest.
	if err := verify(pubKeyPath, imgRef.Name(), true, nil, true); err == nil {
		t.Fatal("verification through moved tag unexpectedly succeeded: " +
			"the old signature must not authenticate the new content")
	}
	if _, _, err := cosign.VerifyImageAttestations(ctx, imgRef, checkOpts); err == nil {
		t.Fatal("library verification through moved tag unexpectedly succeeded")
	}

	// The new digest has no signature package; signature package discovery
	// remains bound to the original object.
	if got := referrerCount(t, secondDigest); got != 0 {
		t.Fatalf("expected no signature packages on new digest, got %d", got)
	}
	if got := referrerCount(t, firstDigest); got != 1 {
		t.Fatalf("original signature package must remain attached to the "+
			"original digest, got %d", got)
	}

	// The original signature still verifies the original artifact, both by
	// digest and through the alias tag that still points at it.
	if err := verify(pubKeyPath, firstDigest.Name(), true, nil, true); err != nil {
		t.Fatalf("verifying original signature by digest after retag: %v", err)
	}
	if err := verify(pubKeyPath, aliasRef.Name(), true, nil, true); err != nil {
		t.Fatalf("verifying original signature through alias after retag: %v", err)
	}
	if _, _, err := cosign.VerifyImageAttestations(ctx, firstDigest, checkOpts); err != nil {
		t.Fatalf("library verification of original digest after retag: %v", err)
	}
}

// TestAttestVerifyRetagKeepsObjectOwnership covers the same moving-tag scenario
// for in-toto attestations. The attestation claim (statement subject) and the
// signature package discovered via the referrers API must stay bound to the
// same object digest after the tag is repointed.
func TestAttestVerifyRetagKeepsObjectOwnership(t *testing.T) {
	repo, stop := reg(t)
	defer stop()
	td := t.TempDir()

	ctx := context.Background()
	regClientOpts := registryClientOpts(ctx)

	_, privKeyPath, pubKeyPath := keypair(t, td)

	imgRef, err := name.ParseReference(path.Join(repo, "cosign-retag-attest:release"),
		name.WeakValidation)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Publish and attest the first image.
	firstDigest := pushRandomImage(t, imgRef)
	t.Cleanup(func() {
		_ = remote.Delete(imgRef, regClientOpts...)
	})

	predicatePath := path.Join(td, "predicate.json")
	if err := os.WriteFile(predicatePath,
		[]byte(`{ "buildType": "x", "builder": { "id": "2" }, "recipe": {} }`),
		0o600); err != nil {
		t.Fatal(err)
	}

	attestCmd := attest.AttestCommand{
		KeyOpts: options.KeyOpts{
			KeyRef:           privKeyPath,
			PassFunc:         passFunc,
			SkipConfirmation: true,
		},
		PredicatePath: predicatePath,
		PredicateType: "slsaprovenance",
	}
	if err := attestCmd.Exec(ctx, imgRef.Name()); err != nil {
		t.Fatalf("attesting image: %v", err)
	}
	t.Cleanup(func() { cleanupDigestAttachments(t, firstDigest) })

	// The attestation statement subject names the original digest only.
	statements := fetchBundleStatements(t, firstDigest)
	assertSubjectDigest(t, statements, digestHash(t, firstDigest))

	// CheckClaims enforces the IntotoSubjectClaimVerifier contract: the
	// statement subject digest must equal the digest the tag resolves to.
	verifyAttestation := cliverify.VerifyAttestationCommand{
		KeyRef:        pubKeyPath,
		PredicateType: "slsaprovenance",
		CheckClaims:   true,
		IgnoreTlog:    true,
		MaxWorkers:    10,
	}
	if err := verifyAttestation.Exec(ctx, []string{imgRef.Name()}); err != nil {
		t.Fatalf("verifying attestation through original tag: %v", err)
	}
	if err := verifyAttestation.Exec(ctx, []string{firstDigest.Name()}); err != nil {
		t.Fatalf("verifying attestation by digest: %v", err)
	}

	// Claim validation rejects an attestation whose subject names a different
	// digest. Exercise the contract directly to prove the claim check is what
	// binds the signed statement to the resolved artifact.
	envelopeBytes, err := json.Marshal(fetchEnvelope(t, firstDigest))
	if err != nil {
		t.Fatalf("marshaling DSSE envelope: %v", err)
	}
	claimSig, err := static.NewAttestation(envelopeBytes)
	if err != nil {
		t.Fatalf("building static attestation: %v", err)
	}
	wrongHash := v1.Hash{
		Algorithm: "sha256",
		Hex:       "0000000000000000000000000000000000000000000000000000000000000000",
	}
	if err := cosign.IntotoSubjectClaimVerifier(claimSig, wrongHash, nil); err == nil {
		t.Fatal("IntotoSubjectClaimVerifier accepted a mismatched subject digest")
	}
	if err := cosign.IntotoSubjectClaimVerifier(claimSig, digestHash(t, firstDigest), nil); err != nil {
		t.Fatalf("IntotoSubjectClaimVerifier rejected matching subject digest: %v", err)
	}

	// Only the original digest owns the attestation package.
	if got := referrerCount(t, firstDigest); got != 1 {
		t.Fatalf("expected one attestation package on original digest, got %d", got)
	}

	// 2. Repoint the tag at new content.
	secondDigest := pushRandomImage(t, imgRef)
	t.Cleanup(func() {
		_ = remote.Delete(secondDigest, regClientOpts...)
	})
	if secondDigest.Identifier() == firstDigest.Identifier() {
		t.Fatal("test setup error: retag must produce a different digest")
	}

	// Verification through the moved tag fails: referrers discovery for the
	// new digest finds no attestation package.
	if err := verifyAttestation.Exec(ctx, []string{imgRef.Name()}); err == nil {
		t.Fatal("attestation verification through moved tag unexpectedly " +
			"succeeded: claim verification and package discovery must stay " +
			"bound to the original object")
	}

	// Object ownership is unchanged by the tag move.
	if got := referrerCount(t, secondDigest); got != 0 {
		t.Fatalf("expected no attestation packages on new digest, got %d", got)
	}
	if got := referrerCount(t, firstDigest); got != 1 {
		t.Fatalf("original attestation package must remain attached to the "+
			"original digest, got %d", got)
	}

	// The original attestation still verifies against the original digest.
	if err := verifyAttestation.Exec(ctx, []string{firstDigest.Name()}); err != nil {
		t.Fatalf("verifying original attestation by digest after retag: %v", err)
	}
	postRetagStatements := fetchBundleStatements(t, firstDigest)
	assertSubjectDigest(t, postRetagStatements, digestHash(t, firstDigest))
}
