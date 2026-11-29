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
	"crypto/x509"
	"testing"

	"github.com/sigstore/cosign/v3/internal/test"
	"github.com/stretchr/testify/assert"
)

const (
	testSubject = "foo@example.com"
	testIssuer  = "example issuer"
)

func newTestCertificate(t *testing.T, subject, issuer string) *x509.Certificate {
	t.Helper()
	rootCert, rootKey, err := test.GenerateRootCa()
	assert.NoError(t, err)
	leafCert, _, err := test.GenerateLeafCert(subject, issuer, rootCert, rootKey)
	assert.NoError(t, err)
	return leafCert
}

func TestCheckCertificatePolicyMultipleIdentities(t *testing.T) {
	cert := newTestCertificate(t, testSubject, testIssuer)

	for _, tc := range []struct {
		name       string
		identities []Identity
		wantErr    bool
	}{
		{
			name: "single group matches",
			identities: []Identity{
				{Issuer: testIssuer, Subject: testSubject},
			},
		},
		{
			name: "multiple groups, first group matches",
			identities: []Identity{
				{Issuer: testIssuer, Subject: testSubject},
				{Issuer: "other issuer", Subject: "bar@example.com"},
			},
		},
		{
			name: "multiple groups, last group matches",
			identities: []Identity{
				{Issuer: "other issuer", Subject: "bar@example.com"},
				{Issuer: testIssuer, Subject: testSubject},
			},
		},
		{
			name: "no group fully matches",
			identities: []Identity{
				{Issuer: testIssuer, Subject: "bar@example.com"},
				{Issuer: "other issuer", Subject: testSubject},
			},
			wantErr: true,
		},
		{
			name: "conditions from different groups are not combined",
			// The cert's subject matches the first group while its issuer matches
			// only the second group. Neither group is complete on its own, so the
			// certificate must be rejected rather than accepting a cross-group mix.
			identities: []Identity{
				{Issuer: "other issuer", Subject: testSubject},
				{Issuer: testIssuer, Subject: "bar@example.com"},
			},
			wantErr: true,
		},
		{
			name: "regexp groups, one group fully matches",
			identities: []Identity{
				{IssuerRegExp: ".*not-my-issuer", SubjectRegExp: ".*@otherexample.com"},
				{IssuerRegExp: ".*issuer", SubjectRegExp: ".*@example.com"},
			},
		},
		{
			name: "regexp groups without a complete match",
			identities: []Identity{
				{IssuerRegExp: ".*issuer", SubjectRegExp: ".*@otherexample.com"},
				{IssuerRegExp: ".*not-my-issuer", SubjectRegExp: ".*@example.com"},
			},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckCertificatePolicy(cert, &CheckOpts{Identities: tc.identities})
			if tc.wantErr {
				assert.Error(t, err)
				var verificationFailure *VerificationFailure
				assert.ErrorAs(t, err, &verificationFailure)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckCertificatePolicyNoIdentities(t *testing.T) {
	cert := newTestCertificate(t, testSubject, testIssuer)
	// Without any identity constraints the policy check is a no-op and keeps
	// the pre-existing semantics.
	assert.NoError(t, CheckCertificatePolicy(cert, &CheckOpts{}))
}
