//
// Copyright 2021 The Sigstore Authors.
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
	"path/filepath"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v3/internal/ui"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	"github.com/sigstore/cosign/v3/pkg/cosign/cue"
	"github.com/sigstore/cosign/v3/pkg/cosign/rego"
	"github.com/sigstore/cosign/v3/pkg/oci"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/cosign/v3/pkg/policy"
	sgbundle "github.com/sigstore/sigstore-go/pkg/bundle"
)

// VerifyAttestationCommand verifies a signature on a supplied container image
// nolint
type VerifyAttestationCommand struct {
	options.RegistryOptions
	options.CertVerifyOptions
	options.CommonVerifyOptions
	CheckClaims                  bool
	KeyRef                       string
	CertGithubWorkflowTrigger    string
	CertGithubWorkflowSha        string
	CertGithubWorkflowName       string
	CertGithubWorkflowRepository string
	CertGithubWorkflowRef        string
	IgnoreSCT                    bool
	Sk                           bool
	Slot                         string
	Output                       string
	PredicateType                string
	Policies                     []string
	LocalImage                   bool
	NameOptions                  []name.Option
	IgnoreTlog                   bool
	MaxWorkers                   int
	UseSignedTimestamps          bool
}

// Exec runs the verification command.
func (c *VerifyAttestationCommand) Exec(ctx context.Context, images []string) error {
	_, err := c.VerifyAttestationArtifacts(ctx, images)
	return err
}

// VerifyAttestationArtifacts verifies the attestations of every artifact in
// images and returns one result per input, in input order. Every supplied
// artifact is processed even if earlier artifacts fail, so the returned results
// always describe the conclusion for each input.
//
// The returned error is non-nil if any artifact failed. When a single artifact
// is supplied the error is the underlying verification error, preserving the
// existing behavior; with multiple artifacts it is a *VerificationErrors that
// unwraps to the individual failures.
func (c *VerifyAttestationCommand) VerifyAttestationArtifacts(ctx context.Context, images []string) ([]VerificationResult, error) {
	if len(images) == 0 {
		return nil, flag.ErrHelp
	}

	// key and cert identity are mutually exclusive
	if options.NOf(c.KeyRef, c.CertIdentity, c.CertIdentityRegexp) > 1 {
		return nil, &options.KeyAndIdentityParseError{}
	}

	// We can't have both a key and a security key
	if options.NOf(c.KeyRef, c.Sk) > 1 {
		return nil, &options.KeyParseError{}
	}

	var identities []cosign.Identity
	var err error
	if c.KeyRef == "" && !c.Sk {
		identities, err = c.Identities()
		if err != nil {
			return nil, err
		}
	}

	ociremoteOpts, err := c.ClientOpts(ctx)
	if err != nil {
		return nil, fmt.Errorf("constructing client options: %w", err)
	}
	if c.AllowHTTPRegistry || c.AllowInsecure {
		c.NameOptions = append(c.NameOptions, name.Insecure)
	}
	if c.AllowCertificateChain {
		ociremoteOpts = append(ociremoteOpts, ociremote.WithBundleOptions(sgbundle.AllowCertificateChain()))
	}

	co := &cosign.CheckOpts{
		RegistryClientOpts:           ociremoteOpts,
		CertGithubWorkflowTrigger:    c.CertGithubWorkflowTrigger,
		CertGithubWorkflowSha:        c.CertGithubWorkflowSha,
		CertGithubWorkflowName:       c.CertGithubWorkflowName,
		CertGithubWorkflowRepository: c.CertGithubWorkflowRepository,
		CertGithubWorkflowRef:        c.CertGithubWorkflowRef,
		IgnoreSCT:                    c.IgnoreSCT,
		Identities:                   identities,
		IgnoreTlog:                   c.IgnoreTlog,
		MaxWorkers:                   c.MaxWorkers,
		UseSignedTimestamps:          c.UseSignedTimestamps,
		AllowCertificateChain:        c.AllowCertificateChain,
	}
	vOfflineKey := verifyOfflineWithKey(c.KeyRef, c.Sk, co)

	if c.CheckClaims {
		co.ClaimVerifier = cosign.IntotoSubjectClaimVerifier
	}

	err = SetTrustedMaterial(c.TrustedRootPath, vOfflineKey, co)
	if err != nil {
		return nil, fmt.Errorf("setting trusted material: %w", err)
	}

	// User provides a key. Otherwise, verification requires a Fulcio certificate
	// provided in an attached bundle or OCI annotation.
	var closeSV func()
	co.SigVerifier, closeSV, err = LoadVerifierFromKey(ctx, c.KeyRef, c.Slot, c.Sk)
	if err != nil {
		return nil, fmt.Errorf("loading verifier from key opts: %w", err)
	}
	defer closeSV()

	// NB: There are only 2 kinds of verification right now:
	// 1. You gave us the public key explicitly to verify against so co.SigVerifier is non-nil or,
	// 2. We're going to find an x509 certificate on the signature and verify against Fulcio root trust
	// TODO(nsmith5): Refactor this verification logic to pass back _how_ verification
	// was performed so we don't need to use this fragile logic here.
	fulcioVerified := (co.SigVerifier == nil)

	// Policies are a property of the command, not of an individual artifact, so
	// derive them once up front. A policy classification failure is a
	// configuration error and fails the whole invocation before any artifact is
	// processed, rather than being attributed to one artifact.
	var cuePolicies, regoPolicies []string
	for _, p := range c.Policies {
		switch filepath.Ext(p) {
		case ".rego":
			regoPolicies = append(regoPolicies, p)
		case ".cue":
			cuePolicies = append(cuePolicies, p)
		default:
			return nil, errors.New("invalid policy format, expected .cue or .rego")
		}
	}

	// Verify every supplied artifact, collecting one result per input. A failure
	// for one artifact is recorded in its own result instead of aborting the
	// remaining artifacts, so that every input keeps its verification
	// conclusion and failure reason.
	results := make([]VerificationResult, 0, len(images))
	for _, imageRef := range images {
		results = append(results, c.verifyAttestationArtifact(ctx, imageRef, co, cuePolicies, regoPolicies, fulcioVerified))
	}

	printSummary(ctx, "Attestation verification", results)

	return results, verificationError(results)
}

// verifyAttestationArtifact verifies the attestations for a single artifact,
// applies the configured policies, and prints the verification output.
//
// All policy-derived state (matched predicate types, validation errors) is
// local to this artifact so that one artifact's derivation cannot influence
// the conclusion reported for another.
func (c *VerifyAttestationCommand) verifyAttestationArtifact(ctx context.Context, imageRef string, co *cosign.CheckOpts, cuePolicies, regoPolicies []string, fulcioVerified bool) VerificationResult {
	var verified []oci.Signature
	var bundleVerified bool
	var err error
	// Keep using the reference exactly as supplied, which is what this command
	// has always printed in its verification header.
	displayName := imageRef

	if c.LocalImage {
		verified, bundleVerified, err = cosign.VerifyLocalImageAttestations(ctx, imageRef, co)
		if err != nil {
			return VerificationResult{Reference: displayName, Err: err}
		}
	} else {
		ref, parseErr := name.ParseReference(imageRef, c.NameOptions...)
		if parseErr != nil {
			return VerificationResult{Reference: imageRef, Err: parseErr}
		}

		verified, bundleVerified, err = cosign.VerifyImageAttestations(ctx, ref, co, c.NameOptions...)
		if err != nil {
			return VerificationResult{Reference: displayName, Err: err}
		}
	}

	var checked []oci.Signature
	var validationErrors []error
	// To aid in determining if there's a mismatch in what predicateType
	// we're looking for and what we checked, keep track of them here so
	// that we can help the user figure out if there's a typo, etc.
	checkedPredicateTypes := []string{}
	for _, vp := range verified {
		payload, gotPredicateType, err := policy.AttestationToPayloadJSON(ctx, c.PredicateType, vp)
		if err != nil {
			return VerificationResult{Reference: displayName, Err: fmt.Errorf("converting to consumable policy validation: %w", err)}
		}
		checkedPredicateTypes = append(checkedPredicateTypes, gotPredicateType)
		if len(payload) == 0 {
			// This is not the predicate type we're looking for.
			continue
		}

		if len(cuePolicies) > 0 {
			ui.Infof(ctx, "will be validating against CUE policies: %v", cuePolicies)
			cueValidationErr := cue.ValidateJSON(payload, cuePolicies)
			if cueValidationErr != nil {
				validationErrors = append(validationErrors, cueValidationErr)
				continue
			}
		}

		if len(regoPolicies) > 0 {
			ui.Infof(ctx, "will be validating against Rego policies: %v", regoPolicies)
			regoValidationErrs := rego.ValidateJSON(payload, regoPolicies)
			if len(regoValidationErrs) > 0 {
				validationErrors = append(validationErrors, regoValidationErrs...)
				continue
			}
		}

		checked = append(checked, vp)
	}

	if len(validationErrors) > 0 {
		ui.Infof(ctx, "There are %d number of errors occurred during the validation:\n", len(validationErrors))
		for _, v := range validationErrors {
			ui.Infof(ctx, "- %v", v)
		}
		return VerificationResult{Reference: displayName, Err: fmt.Errorf("%d validation errors occurred", len(validationErrors))}
	}

	if len(checked) == 0 {
		return VerificationResult{
			Reference: displayName,
			Err:       fmt.Errorf("none of the attestations matched the predicate type: %s, found: %s", c.PredicateType, strings.Join(checkedPredicateTypes, ",")),
		}
	}

	// TODO: add CUE validation report to `PrintVerificationHeader`.
	PrintVerificationHeader(ctx, displayName, co, bundleVerified, fulcioVerified)
	// The attestations are always JSON, so use the raw "text" mode for outputting them instead of conversion
	PrintVerification(ctx, checked, "text")

	return VerificationResult{
		Reference:      displayName,
		Verified:       checked,
		BundleVerified: bundleVerified,
	}
}
