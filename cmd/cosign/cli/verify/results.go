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
	"fmt"
	"strings"

	"github.com/sigstore/cosign/v3/internal/ui"
	"github.com/sigstore/cosign/v3/pkg/oci"
)

// VerificationResult records the outcome of verifying a single artifact.
//
// A result is produced for every artifact that was supplied to a verification
// command, whether it succeeded or failed, so that a failure for one artifact
// never hides the outcome of the others. Successful results keep the actual
// artifact reference and the signatures (or attestations) that were verified
// for that artifact.
type VerificationResult struct {
	// Reference identifies the artifact that was verified. For OCI references
	// this is the parsed reference name; for local images it is the local path.
	Reference string

	// Verified holds the signatures or attestations that passed verification
	// for this artifact. It is only populated when Err is nil.
	Verified []oci.Signature

	// BundleVerified reports whether at least one bundle was verified offline
	// for this artifact.
	BundleVerified bool

	// Err is the reason this artifact failed verification, or nil on success.
	Err error
}

// Succeeded reports whether verification of this artifact passed.
func (r VerificationResult) Succeeded() bool {
	return r.Err == nil
}

// printSummary prints a one-line-per-artifact summary so that the conclusion
// and failure reason for every input stay attributable, even in a run where
// other artifacts succeeded. It is only printed for multi-artifact runs; the
// output for a single artifact remains unchanged.
func printSummary(ctx context.Context, kind string, results []VerificationResult) {
	if len(results) <= 1 {
		return
	}

	succeeded := 0
	for _, r := range results {
		if r.Err == nil {
			succeeded++
		}
	}

	ui.Infof(ctx, "\n%s summary: %d of %d verified", kind, succeeded, len(results))
	for _, r := range results {
		ref := r.Reference
		if ref == "" {
			ref = "<unknown>"
		}
		if r.Err != nil {
			ui.Infof(ctx, "  %s: FAILED: %v", ref, r.Err)
		} else {
			ui.Infof(ctx, "  %s: verified", ref)
		}
	}
}

// VerificationErrors aggregates the per-artifact results of a verification
// run that processed more than one artifact and had at least one failure.
//
// It implements Unwrap so that callers can still detect the underlying cosign
// error types (for example ErrNoMatchingAttestations) with errors.As/errors.Is,
// and therefore keep deriving the same exit codes as before.
type VerificationErrors struct {
	// Results contains one entry per supplied artifact, in input order.
	Results []VerificationResult
}

// Error summarizes the verification conclusion for every artifact.
func (e *VerificationErrors) Error() string {
	var b strings.Builder
	failed := 0
	for _, r := range e.Results {
		if r.Err != nil {
			failed++
		}
	}
	fmt.Fprintf(&b, "verification failed for %d of %d artifacts", failed, len(e.Results))
	for _, r := range e.Results {
		ref := r.Reference
		if ref == "" {
			ref = "<unknown>"
		}
		if r.Err != nil {
			fmt.Fprintf(&b, "\n  %s: %v", ref, r.Err)
		} else {
			fmt.Fprintf(&b, "\n  %s: verified", ref)
		}
	}
	return b.String()
}

// Unwrap returns the individual failures so that errors.As and errors.Is can
// still find the underlying error types in the aggregation.
func (e *VerificationErrors) Unwrap() []error {
	errs := make([]error, 0, len(e.Results))
	for _, r := range e.Results {
		if r.Err != nil {
			errs = append(errs, r.Err)
		}
	}
	return errs
}

// Failures returns the results for artifacts that failed verification.
func (e *VerificationErrors) Failures() []VerificationResult {
	failures := make([]VerificationResult, 0, len(e.Results))
	for _, r := range e.Results {
		if r.Err != nil {
			failures = append(failures, r)
		}
	}
	return failures
}

// Succeeded returns the results for artifacts that passed verification.
func (e *VerificationErrors) Succeeded() []VerificationResult {
	succeeded := make([]VerificationResult, 0, len(e.Results))
	for _, r := range e.Results {
		if r.Err == nil {
			succeeded = append(succeeded, r)
		}
	}
	return succeeded
}

// verificationError converts per-artifact results into the error returned to
// the caller.
//
// A single artifact keeps the existing behavior of returning its raw error.
// Multiple artifacts return an aggregate error that records every conclusion,
// since a failure for one artifact must not hide the others.
func verificationError(results []VerificationResult) error {
	if len(results) == 1 {
		return results[0].Err
	}
	for _, r := range results {
		if r.Err != nil {
			return &VerificationErrors{Results: results}
		}
	}
	return nil
}
