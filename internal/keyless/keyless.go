// Package keyless checks Sigstore bundles. It is apart from internal/seed so that
// seedtool, which holds the signing key, does not link sigstore-go.
package keyless

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// The arguments below leave these two no reason to fail. They are variables so
// that a test can make them fail, and see the bundle refused.
var (
	newVerifier = verify.NewVerifier
	newIdentity = verify.NewShortCertificateIdentity
)

// VerifyKeyless checks that bundleJSON is a Sigstore bundle in which identity,
// as vouched for by the OIDC provider issuer, signed the file whose sha256 is
// digest. It works offline: rootJSON is the trusted root (Fulcio, the CT log
// and Rekor) committed beside the pins.
//
// Both names are matched exactly and neither may be empty: a bundle proves
// that somebody signed, so "a valid certificate" alone says nothing.
func VerifyKeyless(rootJSON, bundleJSON []byte, digest, issuer, identity string) error {
	if issuer == "" || identity == "" {
		return errors.New("a sigstore pin needs both an issuer and an identity")
	}
	sum, err := hex.DecodeString(digest)
	if err != nil || len(sum) != 32 {
		return fmt.Errorf("sha256 %q is not 64 hex digits", digest)
	}
	tr, err := root.NewTrustedRootFromJSON(rootJSON)
	if err != nil {
		return fmt.Errorf("sigstore trusted root: %w", err)
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return fmt.Errorf("sigstore bundle: %w", err)
	}
	sc, err := b.SignatureContent()
	if err != nil {
		return fmt.Errorf("sigstore bundle: %w", err)
	}
	// An attestation names the file too, but what it says about it is in a
	// predicate nobody here reads.
	if sc.MessageSignatureContent() == nil {
		return errors.New("sigstore bundle: an attestation, not a signature of the file")
	}
	v, err := newVerifier(tr,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1))
	if err != nil {
		return err
	}
	id, err := newIdentity(issuer, "", identity, "")
	if err != nil {
		return err
	}
	if _, err := v.Verify(&b, verify.NewPolicy(
		verify.WithArtifactDigest("sha256", sum),
		verify.WithCertificateIdentity(id))); err != nil {
		return fmt.Errorf("sigstore bundle: %w", err)
	}
	return nil
}
