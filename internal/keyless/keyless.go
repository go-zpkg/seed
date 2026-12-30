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

// impossible unwraps a value whose error the arguments rule out. A failure there
// is a bug in this program, not a bundle to refuse, so it stops loudly: nothing
// is ever accepted because of it.
func impossible[T any](v T, err error) T {
	if err != nil {
		panic("keyless: impossible error: " + err.Error())
	}
	return v
}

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
	// The options are constants, and the two names are known not to be empty.
	v := impossible(verify.NewVerifier(tr,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1)))
	id := impossible(verify.NewShortCertificateIdentity(issuer, "", identity, ""))
	if _, err := v.Verify(&b, verify.NewPolicy(
		verify.WithArtifactDigest("sha256", sum),
		verify.WithCertificateIdentity(id))); err != nil {
		return fmt.Errorf("sigstore bundle: %w", err)
	}
	return nil
}
