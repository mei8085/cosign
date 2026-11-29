//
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

package cosign

import (
	"context"
	"encoding/hex"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// VerifyNewBundle verifies a Sigstore bundle with the given parameters
func VerifyNewBundle(_ context.Context, co *CheckOpts, artifactPolicyOption verify.ArtifactPolicyOption, bundle verify.SignedEntity) (*verify.VerificationResult, error) {
	// Copy co so rekorV2Bundle's UseSignedTimestamps write stays per-call and
	// doesn't race a *CheckOpts shared across goroutines.
	// TODO(cody)(cosign v4): Consider changing function signature to take a
	// non-pointer CheckOpts and avoid this copy.
	coCopy := *co
	if err := rekorV2Bundle(bundle, &coCopy); err != nil {
		return nil, err
	}
	trustedMaterial, verifierOptions, policyOptions, err := coCopy.verificationOptions()
	if err != nil {
		return nil, err
	}
	verifier, err := verify.NewVerifier(trustedMaterial, verifierOptions...)
	if err != nil {
		return nil, err
	}
	return verifier.Verify(bundle, verify.NewPolicy(artifactPolicyOption, policyOptions...))
}

// rekorV2Bundle checks which time evidence in a bundle can actually be trusted
// to establish the signing time, and mandates that a signed timestamp is
// provided when no verifiable transparency log integrated time is available.
// Unlike Rekor v1, Rekor v2 does not provide timestamps, and so when verifying
// short-lived certificates, users either explicitly need to specify
// --use-signed-timestamps, or we'll opportunistically set it here.
// This check does nothing if users skip transparency log verification or
// provide a key, since a trusted timestamp is unneeded.
// An integrated time is only treated as usable time evidence when the
// configured trust root can verify the log entry carrying it. A bundle may
// carry multiple log entries, and a claimed integrated time from a log the
// trust root cannot verify is not trusted time evidence: it must neither
// suppress the signed timestamp requirement nor otherwise influence the
// selection. Evaluating every entry independently of its position keeps the
// conclusion unchanged no matter how the entries are ordered within the
// bundle. When no entry yields a trusted integrated time and no signed
// timestamp verifies either, verification fails, explicitly rejecting
// material that cannot support the signature's validity.
// There is one edge case that isn't handled - A bundle with a Rekor v2 entry
// with a certificate that should be validated using the current time rather
// than a provided timestamp. If someone runs into this, we can add a flag
// like --use-current-time.
func rekorV2Bundle(bundle verify.SignedEntity, co *CheckOpts) error {
	// Without a transparency log entry, users will need to opt in to verifying timestamps.
	// With a key, there's no need for timestamps.
	if co.IgnoreTlog || co.SigVerifier != nil {
		return nil
	}
	logEntries, err := bundle.TlogEntries()
	if err != nil {
		return err
	}
	var hasRekorV1, hasRekorV2 bool
	for _, logEntry := range logEntries {
		// Rekor v2 entries do not specify an integrated time
		if logEntry.IntegratedTime().IsZero() {
			hasRekorV2 = true
			continue
		}
		// Only count the integrated time if the trust root can verify the
		// entry claiming it. Untrusted time claims do not participate in
		// selecting the time evidence.
		if trustedIntegratedTime(logEntry, co.TrustedMaterial) {
			hasRekorV1 = true
		}
	}
	if hasRekorV2 && !hasRekorV1 {
		co.UseSignedTimestamps = true
	}
	return nil
}

// trustedIntegratedTime reports whether the trusted material can verify the
// log entry carrying an integrated time, mirroring the check sigstore-go
// performs before admitting an entry's integrated time as time evidence.
// Without trusted material no such determination can be made, so the claim is
// taken at face value to preserve the previous behavior; verification fails
// later regardless when no trusted material is configured.
func trustedIntegratedTime(entry *tlog.Entry, tm root.TrustedMaterial) bool {
	if tm == nil {
		return true
	}
	_, ok := tm.RekorLogs()[hex.EncodeToString([]byte(entry.LogKeyID()))]
	return ok
}
