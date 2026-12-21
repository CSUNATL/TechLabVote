// Package blind signs ballot access keys without seeing them.
//
// A voter's browser blinds its ballot access key, the server signs the blinded value, and
// the browser removes the blinding. The result is an ordinary signature over the
// ballot access key that the server has never seen and cannot connect to the voter.
//
// All cryptographic arithmetic is done by an established library (ANON-17). The
// same package is compiled into the server and, as WebAssembly, into the page, so
// the two sides cannot disagree. The scheme is RSABSSA-SHA384-PSS-Deterministic
// from RFC 9474. "Deterministic" is safe here because a ballot access key is itself
// random and cannot be guessed.
package blind

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

const (
	scheme = blindrsa.SHA384PSSDeterministic
	// keyBits is the size of an issue's signing key.
	keyBits = 4096
)

// GenerateKey returns a new signing key. It can take several seconds.
func GenerateKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, keyBits)
}

// Blinding is a blinded message with what is needed to unblind its signature.
type Blinding struct {
	// BlindedMessage is sent to the signer. It carries no information at all about
	// the message.
	BlindedMessage []byte
	// Secret must stay with the voter. Anyone who has it and BlindedMessage can
	// recognise the message.
	Secret []byte
}

// Blind hides a message from the signer.
//
// The library offers no way to save its state between blinding and unblinding, but
// a voter's browser may be closed in between. Secret is therefore a record of the
// random bytes the library consumed, from which Unblind repeats the same steps.
func Blind(publicKey *rsa.PublicKey, message []byte) (Blinding, error) {
	var consumed bytes.Buffer
	blindedMessage, _, err := blindUsing(io.TeeReader(rand.Reader, &consumed), publicKey, message)
	if err != nil {
		return Blinding{}, err
	}
	return Blinding{BlindedMessage: blindedMessage, Secret: consumed.Bytes()}, nil
}

// Unblind turns the signer's answer into a signature over message, which must be
// the one given to Blind. It fails if the signer did not sign correctly.
func Unblind(publicKey *rsa.PublicKey, message, secret, blindSignature []byte) ([]byte, error) {
	_, state, err := blindUsing(bytes.NewReader(secret), publicKey, message)
	if err != nil {
		return nil, err
	}
	client, err := blindrsa.NewClient(scheme, publicKey)
	if err != nil {
		return nil, err
	}
	signature, err := client.Finalize(state, blindSignature)
	if err != nil {
		return nil, fmt.Errorf("unblind signature: %w", err)
	}
	return signature, nil
}

// blindUsing blinds a message with the given source of random bytes. The same
// bytes always give the same result.
func blindUsing(random io.Reader, publicKey *rsa.PublicKey, message []byte) ([]byte, blindrsa.State, error) {
	client, err := blindrsa.NewClient(scheme, publicKey)
	if err != nil {
		return nil, blindrsa.State{}, err
	}
	blindedMessage, state, err := client.Blind(random, message)
	if err != nil {
		return nil, blindrsa.State{}, fmt.Errorf("blind message: %w", err)
	}
	return blindedMessage, state, nil
}

// Sign signs a blinded message. It learns nothing about the message inside, so the
// caller must decide on other grounds whether the sender may have a signature.
func Sign(privateKey *rsa.PrivateKey, blindedMessage []byte) ([]byte, error) {
	blindSignature, err := blindrsa.NewSigner(privateKey).BlindSign(blindedMessage)
	if err != nil {
		return nil, fmt.Errorf("sign blinded message: %w", err)
	}
	return blindSignature, nil
}

// Verify returns nil if signature is the signer's signature over message.
func Verify(publicKey *rsa.PublicKey, message, signature []byte) error {
	verifier, err := blindrsa.NewVerifier(scheme, publicKey)
	if err != nil {
		return err
	}
	return verifier.Verify(message, signature)
}
