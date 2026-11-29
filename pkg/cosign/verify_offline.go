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
	"fmt"
	"maps"
	"strings"

	sgroot "github.com/sigstore/sigstore-go/pkg/root"
)

// offlineTrustedMaterial is an immutable, per-verification snapshot of the
// caller-supplied trust material.
//
// Offline bundle verification must reach its conclusion using only the trust
// material that was explicitly provided for this verification call. The
// certificate chain embedded in a signed bundle is evidence to be verified,
// never a trust anchor: chain building still terminates at a root in this
// material. To keep a single verification self-contained, every component is
// copied out of the underlying material at construction time, so later
// mutations (for example a background TUF refresh of a LiveTrustedRoot, or a
// sibling verification sharing the same *CheckOpts) cannot change what this
// verification trusts.
type offlineTrustedMaterial struct {
	sgroot.BaseTrustedMaterial
	timestampingAuthorities []sgroot.TimestampingAuthority
	certificateAuthorities  []sgroot.CertificateAuthority
	rekorLogs               map[string]*sgroot.TransparencyLog
	ctLogs                  map[string]*sgroot.TransparencyLog
}

var _ sgroot.TrustedMaterial = (*offlineTrustedMaterial)(nil)

func (m *offlineTrustedMaterial) TimestampingAuthorities() []sgroot.TimestampingAuthority {
	// Return a copy so callers cannot mutate the per-verification snapshot.
	return append([]sgroot.TimestampingAuthority(nil), m.timestampingAuthorities...)
}

func (m *offlineTrustedMaterial) FulcioCertificateAuthorities() []sgroot.CertificateAuthority {
	return append([]sgroot.CertificateAuthority(nil), m.certificateAuthorities...)
}

func (m *offlineTrustedMaterial) RekorLogs() map[string]*sgroot.TransparencyLog {
	// Maps are copied; the underlying *TransparencyLog values are treated as
	// read-only by the verifier.
	return maps.Clone(m.rekorLogs)
}

func (m *offlineTrustedMaterial) CTLogs() map[string]*sgroot.TransparencyLog {
	return maps.Clone(m.ctLogs)
}

// snapshotTrustedMaterial freezes the explicitly provided trust material into
// an immutable snapshot for a single verification. Every component is copied
// through the TrustedMaterial interface, so network-driven refreshes of a live
// TUF root and other bundles verified against the same shared configuration
// cannot influence this verification.
func snapshotTrustedMaterial(tm sgroot.TrustedMaterial) sgroot.TrustedMaterial {
	if tm == nil {
		return nil
	}
	return &offlineTrustedMaterial{
		timestampingAuthorities: append([]sgroot.TimestampingAuthority(nil), tm.TimestampingAuthorities()...),
		certificateAuthorities:  append([]sgroot.CertificateAuthority(nil), tm.FulcioCertificateAuthorities()...),
		rekorLogs:               maps.Clone(tm.RekorLogs()),
		ctLogs:                  maps.Clone(tm.CTLogs()),
	}
}

// offlineMaterialRequirements describes which trust material components a
// verification policy actually relies on. It is derived from the verifier
// options and signing mode before verification begins.
type offlineMaterialRequirements struct {
	certificate   bool
	transparency  bool
	signedTime    bool
	certificateCT bool
}

// validateOfflineTrustedMaterial verifies that the explicit trust material is
// sufficient for the requested verification policy. Failing here, with a
// precise message, is preferable to surfacing a generic cryptography error (or
// a nil-pointer panic) deep inside the verifier: the caller supplied the
// material, so the caller gets told exactly which part is missing.
func validateOfflineTrustedMaterial(tm sgroot.TrustedMaterial, req offlineMaterialRequirements, withKey bool) error {
	// A public-key verifier is itself an explicit anchor, so key-based
	// verification needs no Fulcio/CT material. It still needs trusted roots
	// for any observer (tlog/TSA) it asks for; those checks run below against
	// the same (possibly nil) material.
	if tm == nil {
		switch {
		case req.transparency && req.signedTime:
			return fmt.Errorf("offline verification requires explicit trust material containing a Rekor transparency log key and a timestamping authority; provide a trusted root via --trusted-root")
		case req.transparency:
			return fmt.Errorf("offline verification requires explicit trust material containing a Rekor transparency log key; provide a trusted root via --trusted-root")
		case req.signedTime:
			return fmt.Errorf("offline verification requires explicit trust material containing a timestamping authority; provide a trusted root via --trusted-root")
		case withKey:
			// Key-only verification with all observer checks disabled: the
			// supplied key is the sole anchor, no trusted root required.
			return nil
		default:
			return fmt.Errorf("offline verification requires explicit trust material: provide a trusted root via --trusted-root (or an explicit verification key)")
		}
	}

	missing := []string{}
	if req.certificate && len(tm.FulcioCertificateAuthorities()) == 0 {
		missing = append(missing, "a Fulcio certificate authority")
	}
	if req.transparency && len(tm.RekorLogs()) == 0 {
		missing = append(missing, "a Rekor transparency log key")
	}
	if req.signedTime && len(tm.TimestampingAuthorities()) == 0 {
		missing = append(missing, "a timestamping authority")
	}
	if req.certificateCT && len(tm.CTLogs()) == 0 {
		missing = append(missing, "a certificate transparency log key")
	}
	if len(missing) > 0 {
		return fmt.Errorf("explicit trust material is insufficient for offline verification: missing %s", strings.Join(missing, " and "))
	}
	return nil
}
