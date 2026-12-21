package blind

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
)

// vector is the RFC 9474 appendix A test vector for the scheme used here.
type vector struct {
	key                            *rsa.PrivateKey
	message, salt, inverse         []byte
	blinded, blindSignature, final []byte
}

func loadVector(t *testing.T) vector {
	t.Helper()
	contents, err := os.ReadFile("testdata/rfc9474.json")
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err := json.Unmarshal(contents, &fields); err != nil {
		t.Fatal(err)
	}
	decode := func(name string) []byte {
		text := strings.TrimPrefix(fields[name], "0x")
		if len(text)%2 == 1 {
			text = "0" + text
		}
		value, err := hex.DecodeString(text)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return value
	}
	number := func(name string) *big.Int { return new(big.Int).SetBytes(decode(name)) }

	key := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: number("n"), E: int(number("e").Int64())},
		D:         number("d"),
		Primes:    []*big.Int{number("p"), number("q")},
	}
	key.Precompute()
	return vector{key, decode("input_msg"), decode("salt"), decode("inv"),
		decode("blinded_msg"), decode("blind_sig"), decode("sig")}
}

// secret returns the random bytes that make the library use the vector's salt and
// blinding factor. The vector gives the inverse of the factor.
func (vector vector) secret() []byte {
	modulus := vector.key.N
	factor := new(big.Int).ModInverse(new(big.Int).SetBytes(vector.inverse), modulus)
	return slices.Concat(vector.salt, factor.FillBytes(make([]byte, vector.key.Size())))
}

func TestPublishedVector(t *testing.T) {
	vector := loadVector(t)
	publicKey := &vector.key.PublicKey

	blinded, _, err := blindUsing(bytes.NewReader(vector.secret()), publicKey, vector.message)
	if err != nil || !bytes.Equal(blinded, vector.blinded) {
		t.Errorf("blinded message differs from the RFC, error %v", err)
	}
	blindSignature, err := Sign(vector.key, vector.blinded)
	if err != nil || !bytes.Equal(blindSignature, vector.blindSignature) {
		t.Errorf("blind signature differs from the RFC, error %v", err)
	}
	signature, err := Unblind(publicKey, vector.message, vector.secret(), vector.blindSignature)
	if err != nil || !bytes.Equal(signature, vector.final) {
		t.Errorf("signature differs from the RFC, error %v", err)
	}
	if err := Verify(publicKey, vector.message, vector.final); err != nil {
		t.Errorf("the RFC's signature was refused: %v", err)
	}
}

func TestRoundTripWithFreshBlinding(t *testing.T) {
	key := loadVector(t).key
	message := []byte("ballot key")
	first, err := Blind(&key.PublicKey, message)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Blind(&key.PublicKey, message)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.BlindedMessage, second.BlindedMessage) {
		t.Error("blinding the same message twice gave the same value")
	}

	blindSignature, err := Sign(key, first.BlindedMessage)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := Unblind(&key.PublicKey, message, first.Secret, blindSignature)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(&key.PublicKey, message, signature); err != nil {
		t.Error(err)
	}
	if Verify(&key.PublicKey, []byte("other key"), signature) == nil {
		t.Error("the signature was accepted for another message")
	}
	if _, err := Unblind(&key.PublicKey, message, second.Secret, blindSignature); err == nil {
		t.Error("unblinding with another blinding's secret succeeded")
	}
	if _, err := Unblind(&key.PublicKey, message, nil, blindSignature); err == nil {
		t.Error("unblinding without a secret succeeded")
	}
}

func TestSignatureFromAnotherKeyIsRefused(t *testing.T) {
	vector := loadVector(t)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if Verify(&otherKey.PublicKey, vector.message, vector.final) == nil {
		t.Error("a signature was accepted under another key")
	}
}

func TestSignRefusesWrongSize(t *testing.T) {
	vector := loadVector(t)
	for _, size := range []int{0, 1, vector.key.Size() - 1, vector.key.Size() + 1} {
		if _, err := Sign(vector.key, make([]byte, size)); err == nil {
			t.Errorf("%d bytes were signed", size)
		}
	}
}
