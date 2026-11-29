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

package verify

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/sigstore/cosign/v3/cmd/cosign/cli/attest"
	"github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v3/cmd/cosign/cli/sign"
	"github.com/sigstore/cosign/v3/internal/ui"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerificationErrorsUnwrap(t *testing.T) {
	noMatch := fmt.Errorf("wrapped: %w", &cosign.ErrNoMatchingAttestations{})
	other := errors.New("boom")

	results := []VerificationResult{
		{Reference: "good"},
		{Reference: "no-bundles", Err: noMatch},
		{Reference: "other", Err: other},
	}

	err := verificationError(results)
	require.Error(t, err)

	// The aggregate must expose the individual error types so that the CLI can
	// still derive the same exit codes as before.
	var aggregate *VerificationErrors
	require.ErrorAs(t, err, &aggregate)
	assert.Len(t, aggregate.Results, 3)
	assert.Len(t, aggregate.Failures(), 2)
	assert.Len(t, aggregate.Succeeded(), 1)

	var noMatchErr *cosign.ErrNoMatchingAttestations
	assert.ErrorAs(t, err, &noMatchErr)
	assert.ErrorIs(t, err, other)
}

func TestVerificationErrorSinglePreservesUnderlyingError(t *testing.T) {
	noMatch := &cosign.ErrNoMatchingAttestations{}

	// A single artifact keeps returning its raw error so existing callers that
	// do type assertions or string matching on it are unaffected.
	err := verificationError([]VerificationResult{{Reference: "only", Err: noMatch}})
	require.Error(t, err)

	var aggregate *VerificationErrors
	assert.False(t, errors.As(err, &aggregate))
	var noMatchErr *cosign.ErrNoMatchingAttestations
	assert.ErrorAs(t, err, &noMatchErr)
}

func TestVerificationErrorAllSucceeded(t *testing.T) {
	err := verificationError([]VerificationResult{
		{Reference: "one"},
		{Reference: "two"},
	})
	assert.NoError(t, err)
}

func TestVerificationErrorsMessageReportsEveryArtifact(t *testing.T) {
	err := verificationError([]VerificationResult{
		{Reference: "good"},
		{Reference: "bad", Err: errors.New("no matching signatures exist")},
	})
	require.Error(t, err)
	msg := err.Error()
	assert.Contains(t, msg, "verification failed for 1 of 2 artifacts")
	assert.Contains(t, msg, "good: verified")
	assert.Contains(t, msg, "bad: no matching signatures exist")
}

// TestVerifyArtifactsContinuesAfterFailure verifies that a failure for one
// artifact does not hide the conclusions for the other artifacts.
func TestVerifyArtifactsContinuesAfterFailure(t *testing.T) {
	s := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	defer s.Close()

	host := strings.TrimPrefix(s.URL, "http://")
	signed := host + "/signed:latest"
	unsigned := host + "/unsigned:latest"
	for _, image := range []string{signed, unsigned} {
		ref, err := name.ParseReference(image)
		require.NoError(t, err)
		require.NoError(t, remote.Write(ref, empty.Image))
	}

	keys, err := cosign.GenerateKeyPair(func(bool) ([]byte, error) { return nil, nil })
	require.NoError(t, err)
	dir := t.TempDir()
	privateKey := filepath.Join(dir, "cosign.key")
	publicKey := filepath.Join(dir, "cosign.pub")
	require.NoError(t, os.WriteFile(privateKey, keys.PrivateBytes, 0o600))
	require.NoError(t, os.WriteFile(publicKey, keys.PublicBytes, 0o600))
	ko := options.KeyOpts{KeyRef: privateKey, PassFunc: func(bool) ([]byte, error) { return nil, nil }, SkipConfirmation: true}
	require.NoError(t, sign.SignCmd(t.Context(), &options.RootOptions{Timeout: options.DefaultTimeout}, ko, options.SignOptions{Upload: true}, []string{signed}))

	cmd := VerifyCommand{KeyRef: publicKey, IgnoreTlog: true, CheckClaims: true}

	var results []VerificationResult
	var verifyErr error
	var summary string
	summary = ui.RunWithTestCtx(func(ctx context.Context, _ ui.WriteFunc) {
		results, verifyErr = cmd.VerifyArtifacts(ctx, []string{signed, unsigned, signed})
	})

	// The aggregate error must still be recognizable, and keep the original
	// no-bundles failure discoverable.
	require.Error(t, verifyErr)
	require.ErrorContains(t, verifyErr, "no valid bundles exist in registry")

	// One result per input, in input order, with the actual reference recorded.
	require.Len(t, results, 3)
	assert.Equal(t, signed, results[0].Reference)
	assert.Equal(t, unsigned, results[1].Reference)
	assert.Equal(t, signed, results[2].Reference)

	// The signed artifacts keep their real verified signatures, and are not
	// masked by the failing one.
	assert.True(t, results[0].Succeeded())
	assert.NotEmpty(t, results[0].Verified)
	assert.True(t, results[2].Succeeded())
	assert.NotEmpty(t, results[2].Verified)

	// The unsigned artifact reports its own failure reason.
	assert.False(t, results[1].Succeeded())
	assert.ErrorContains(t, results[1].Err, "no valid bundles exist in registry")

	// The summary attributes every conclusion and failure reason to its input.
	assert.Contains(t, summary, "Verification summary: 2 of 3 verified")
	assert.Contains(t, summary, signed+": verified")
	assert.Contains(t, summary, unsigned+": FAILED:")
}

// TestVerifyArtifactsSingleArtifactOutputUnchanged verifies that a single
// artifact run keeps the original output and does not print the multi-artifact
// summary, so existing single-object usage is unaffected.
func TestVerifyArtifactsSingleArtifactOutputUnchanged(t *testing.T) {
	s := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	defer s.Close()

	host := strings.TrimPrefix(s.URL, "http://")
	signed := host + "/single:latest"
	ref, err := name.ParseReference(signed)
	require.NoError(t, err)
	require.NoError(t, remote.Write(ref, empty.Image))

	keys, err := cosign.GenerateKeyPair(func(bool) ([]byte, error) { return nil, nil })
	require.NoError(t, err)
	dir := t.TempDir()
	privateKey := filepath.Join(dir, "cosign.key")
	publicKey := filepath.Join(dir, "cosign.pub")
	require.NoError(t, os.WriteFile(privateKey, keys.PrivateBytes, 0o600))
	require.NoError(t, os.WriteFile(publicKey, keys.PublicBytes, 0o600))
	ko := options.KeyOpts{KeyRef: privateKey, PassFunc: func(bool) ([]byte, error) { return nil, nil }, SkipConfirmation: true}
	require.NoError(t, sign.SignCmd(t.Context(), &options.RootOptions{Timeout: options.DefaultTimeout}, ko, options.SignOptions{Upload: true}, []string{signed}))

	cmd := VerifyCommand{KeyRef: publicKey, IgnoreTlog: true, CheckClaims: true}

	var results []VerificationResult
	var verifyErr error
	output := ui.RunWithTestCtx(func(ctx context.Context, _ ui.WriteFunc) {
		results, verifyErr = cmd.VerifyArtifacts(ctx, []string{signed})
	})

	require.NoError(t, verifyErr)
	require.Len(t, results, 1)
	assert.True(t, results[0].Succeeded())
	assert.NotEmpty(t, results[0].Verified)
	assert.NotContains(t, output, "summary", "single artifact runs must not print a multi-artifact summary")
	assert.Contains(t, output, "Verification for "+signed+" --")
}

func TestVerifyArtifactsEmptyInput(t *testing.T) {
	cmd := VerifyCommand{}
	results, err := cmd.VerifyArtifacts(t.Context(), nil)
	assert.ErrorIs(t, err, flag.ErrHelp)
	assert.Nil(t, results)
}

// TestVerifyAttestationArtifactsContinuesAfterFailure verifies that a failed
// attestation check for one artifact does not hide the conclusion for the
// others, and that per-artifact policy derivation (which predicate types were
// matched) does not leak between artifacts.
func TestVerifyAttestationArtifactsContinuesAfterFailure(t *testing.T) {
	s := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	defer s.Close()

	host := strings.TrimPrefix(s.URL, "http://")
	slsaAttested := host + "/slsa:latest"
	otherPredicate := host + "/other:latest"
	unattested := host + "/unattested:latest"
	for _, image := range []string{slsaAttested, otherPredicate, unattested} {
		ref, err := name.ParseReference(image)
		require.NoError(t, err)
		require.NoError(t, remote.Write(ref, empty.Image))
	}

	dir := t.TempDir()
	keys, err := cosign.GenerateKeyPair(func(bool) ([]byte, error) { return nil, nil })
	require.NoError(t, err)
	privateKey := filepath.Join(dir, "cosign.key")
	publicKey := filepath.Join(dir, "cosign.pub")
	require.NoError(t, os.WriteFile(privateKey, keys.PrivateBytes, 0o600))
	require.NoError(t, os.WriteFile(publicKey, keys.PublicBytes, 0o600))

	slsaPredicate := filepath.Join(dir, "slsa.json")
	require.NoError(t, os.WriteFile(slsaPredicate, []byte(`{"buildType":"x","builder":{"id":"2"},"recipe":{}}`), 0o600))
	customPredicate := filepath.Join(dir, "custom.json")
	require.NoError(t, os.WriteFile(customPredicate, []byte(`{"anything":"goes"}`), 0o600))

	keyOpts := options.KeyOpts{
		KeyRef:           privateKey,
		PassFunc:         func(bool) ([]byte, error) { return nil, nil },
		SkipConfirmation: true,
	}
	// The first artifact carries the SLSA predicate the command looks for; the
	// second carries a different predicate type, which must be reported as a
	// per-artifact mismatch rather than poisoning the SLSA artifact's result.
	require.NoError(t, (&attest.AttestCommand{
		KeyOpts:       keyOpts,
		PredicatePath: slsaPredicate,
		PredicateType: options.PredicateSLSA,
	}).Exec(t.Context(), slsaAttested))
	require.NoError(t, (&attest.AttestCommand{
		KeyOpts:       keyOpts,
		PredicatePath: customPredicate,
		PredicateType: options.PredicateCustom,
	}).Exec(t.Context(), otherPredicate))

	cmd := VerifyAttestationCommand{
		KeyRef:        publicKey,
		IgnoreTlog:    true,
		CheckClaims:   true,
		PredicateType: options.PredicateSLSA,
	}

	var results []VerificationResult
	var verifyErr error
	var summary string
	summary = ui.RunWithTestCtx(func(ctx context.Context, _ ui.WriteFunc) {
		results, verifyErr = cmd.VerifyAttestationArtifacts(ctx, []string{slsaAttested, otherPredicate, unattested, slsaAttested})
	})

	require.Error(t, verifyErr)
	require.Len(t, results, 4)
	assert.Equal(t, slsaAttested, results[0].Reference)
	assert.Equal(t, otherPredicate, results[1].Reference)
	assert.Equal(t, unattested, results[2].Reference)
	assert.Equal(t, slsaAttested, results[3].Reference)

	// Both SLSA attestation checks keep their verified attestations even though
	// the other artifacts failed.
	assert.True(t, results[0].Succeeded())
	assert.NotEmpty(t, results[0].Verified)
	assert.True(t, results[3].Succeeded())
	assert.NotEmpty(t, results[3].Verified)

	// The predicate mismatch is attributed only to the artifact that carried the
	// other predicate type.
	assert.False(t, results[1].Succeeded())
	assert.ErrorContains(t, results[1].Err, "none of the attestations matched the predicate type")

	// The unsigned artifact reports its own failure reason.
	assert.False(t, results[2].Succeeded())
	assert.Error(t, results[2].Err)

	assert.Contains(t, summary, "Attestation verification summary: 2 of 4 verified")
	assert.Contains(t, summary, otherPredicate+": FAILED:")
	assert.Contains(t, summary, unattested+": FAILED:")
}
