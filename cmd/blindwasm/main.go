//go:build js && wasm

// Command blindwasm makes package blind available to the voting page. It is
// compiled to WebAssembly by deploy/build.sh.
//
// It defines the global object blindSignatures with two functions. Their arguments
// and results are Uint8Arrays; the issue's public key is in PKIX form. On failure
// they return an object whose only property is "error", since Go code cannot throw
// JavaScript exceptions.
//
//	blind(publicKey, message) → {blindedMessage, secret}
//	unblind(publicKey, message, secret, blindSignature) → {signature}
package main

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"syscall/js"

	"vote.techlab.csun.edu/votingapp/internal/blind"
)

func main() {
	js.Global().Set("blindSignatures", map[string]any{
		"blind":   js.FuncOf(blindMessage),
		"unblind": js.FuncOf(unblindSignature),
	})
	// The functions exist only while the program runs.
	select {}
}

// blindMessage implements blind.
func blindMessage(_ js.Value, arguments []js.Value) any {
	publicKey, inputs, err := readArguments(arguments, 2)
	if err != nil {
		return failure(err)
	}
	blinding, err := blind.Blind(publicKey, inputs[1])
	if err != nil {
		return failure(err)
	}
	return map[string]any{
		"blindedMessage": toJavaScript(blinding.BlindedMessage),
		"secret":         toJavaScript(blinding.Secret),
	}
}

// unblindSignature implements unblind. It succeeds only if the result is a valid
// signature.
func unblindSignature(_ js.Value, arguments []js.Value) any {
	publicKey, inputs, err := readArguments(arguments, 4)
	if err != nil {
		return failure(err)
	}
	signature, err := blind.Unblind(publicKey, inputs[1], inputs[2], inputs[3])
	if err != nil {
		return failure(err)
	}
	return map[string]any{"signature": toJavaScript(signature)}
}

// readArguments copies the arguments and parses the first as the public key.
func readArguments(arguments []js.Value, expected int) (*rsa.PublicKey, [][]byte, error) {
	if len(arguments) != expected {
		return nil, nil, fmt.Errorf("expected %d arguments, received %d", expected, len(arguments))
	}
	inputs := make([][]byte, expected)
	for position, argument := range arguments {
		if !argument.InstanceOf(js.Global().Get("Uint8Array")) {
			return nil, nil, errors.New("arguments must be Uint8Arrays")
		}
		inputs[position] = make([]byte, argument.Length())
		js.CopyBytesToGo(inputs[position], argument)
	}

	parsed, err := x509.ParsePKIXPublicKey(inputs[0])
	if err != nil {
		return nil, nil, errors.New("the issue's public key is malformed")
	}
	publicKey, isRSA := parsed.(*rsa.PublicKey)
	if !isRSA {
		return nil, nil, errors.New("the issue's public key is not an RSA key")
	}
	return publicKey, inputs, nil
}

// toJavaScript copies bytes into a new Uint8Array.
func toJavaScript(data []byte) js.Value {
	array := js.Global().Get("Uint8Array").New(len(data))
	js.CopyBytesToJS(array, data)
	return array
}

// failure returns the object that reports an error.
func failure(err error) any {
	return map[string]any{"error": err.Error()}
}
